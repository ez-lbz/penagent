from __future__ import annotations

from collections import deque

from penagent.models import ActionRequest, ToolResponse


DEFAULT_TOOL_INDEX = {
    "recon:homepage": "browser",
    "attack:homepage-no-entry": "dirscan",
    "attack:parameter-injection": "sqlmap",
    "attack:frontend-signature": "browser",
    "attack:multi-step-logic": "python",
    "attack:xss-injection": "browser",
    "attack:xxe-injection": "browser",
    "attack:prototype-pollution": "browser",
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
