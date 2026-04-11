from __future__ import annotations

from collections import deque

from penagent.models import ActionRequest, ToolResponse


DEFAULT_TOOL_INDEX = {
    "recon:homepage": "http_request",
    "attack:homepage-no-entry": "dirscan",
    "attack:parameter-injection": "sqlmap",
    "attack:frontend-signature": "http_request",
    "attack:multi-step-logic": "python_poc",
    "attack:xss-injection": "http_request",
    "attack:xxe-injection": "http_request",
    "attack:prototype-pollution": "http_request",
    "attack:inspect-discovered-path": "http_request",
    "attack:inspect-structured-resource": "http_request",
    "attack:probe-discovered-endpoint": "http_request",
    "attack:probe-auth-surface": "http_request",
    "attack:enumerate-api-surface": "http_request",
    "attack:inspect-admin-surface": "http_request",
    "attack:fuzz-content-surface": "kali_shell",
    "attack:run-shell-recon": "kali_shell",
    "attack:execute-python-poc": "python_poc",
}


class ToolRegistry:
    def __init__(self, rules: dict[str, str] | None = None) -> None:
        self._tools: dict[str, object] = {}
        self._rules = dict(rules or DEFAULT_TOOL_INDEX)

    def register(self, tool) -> None:
        self._tools[tool.name] = tool

    def recommend_tool(self, scenario: str) -> str | None:
        tool_name = self._rules.get(scenario)
        if tool_name in self._tools:
            return tool_name
        return None

    def execute(self, request: ActionRequest) -> ToolResponse:
        tool = self._tools.get(request.tool_name)
        if tool is None:
            return ToolResponse(
                success=False,
                evidence=f"未注册工具: {request.tool_name}",
                reason="tool-not-found",
            )
        return tool.execute(request)


class ScriptedTool:
    """Safe test/demonstration tool that replays predefined responses."""

    def __init__(self, name: str, responses: dict[str, list[ToolResponse]]) -> None:
        self.name = name
        self._responses = {
            scenario: deque(items)
            for scenario, items in responses.items()
        }

    def execute(self, request: ActionRequest) -> ToolResponse:
        queue = self._responses.get(request.scenario)
        if not queue:
            return ToolResponse(
                success=False,
                evidence=f"{self.name} 未定义场景 {request.scenario} 的脚本响应",
                reason="missing-script",
            )
        return queue.popleft()
