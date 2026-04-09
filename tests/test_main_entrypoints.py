import unittest

from penagent.__main__ import _build_demo_registry, _build_runtime_registry
from penagent.browser_tool import AgentBrowserTool
from penagent.tools import ScriptedTool


class MainEntrypointTests(unittest.TestCase):
    def test_demo_registry_keeps_scripted_browser(self):
        registry = _build_demo_registry(mode="success")
        self.assertIsInstance(registry._tools["browser"], ScriptedTool)

    def test_runtime_registry_uses_agent_browser_tool(self):
        registry = _build_runtime_registry()
        self.assertIsInstance(registry._tools["browser"], AgentBrowserTool)
        self.assertIn("dirscan", registry._tools)
        self.assertIn("sqlmap", registry._tools)
        self.assertIsInstance(registry._tools["sqlmap"], ScriptedTool)


if __name__ == "__main__":
    unittest.main()
