from __future__ import annotations

import shutil

from penagent.models import ActionRequest, ToolResponse


class AgentBrowserTool:
    def __init__(self, cli_command: str = "agent-browser") -> None:
        self.name = "browser"
        self.cli_command = cli_command

    def execute(self, request: ActionRequest) -> ToolResponse:
        if shutil.which(self.cli_command) is None:
            return ToolResponse(
                success=False,
                evidence=f"agent-browser CLI not found: {self.cli_command}",
                reason="tool-missing",
            )
        return ToolResponse(
            success=False,
            evidence=f"agent-browser CLI available but scenario not implemented: {request.scenario}",
            reason="command-failed",
        )
