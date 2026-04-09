import unittest

from penagent.browser_tool import AgentBrowserTool
from penagent.models import ActionRequest


class AgentBrowserToolTests(unittest.TestCase):
    def test_returns_tool_missing_when_cli_is_unavailable(self):
        tool = AgentBrowserTool(cli_command="missing-agent-browser")

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="收集首页特征并建立首轮攻击面",
                payload={"target": "http://target.local"},
            )
        )

        self.assertFalse(response.success)
        self.assertEqual("tool-missing", response.reason)
        self.assertIn("agent-browser", response.evidence)


if __name__ == "__main__":
    unittest.main()
