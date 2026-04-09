import unittest

from penagent.browser_tool import AgentBrowserTool
from penagent.models import ActionRequest


class FakeExecutor:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, command, timeout_seconds):
        self.calls.append((command, timeout_seconds))
        if not self.responses:
            raise AssertionError("unexpected browser command")
        return self.responses.pop(0)


class AgentBrowserToolTests(unittest.TestCase):
    def test_returns_tool_missing_when_cli_is_unavailable(self):
        tool = AgentBrowserTool(cli_command="missing-agent-browser")
        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="collect homepage",
                payload={"target": "http://target.local"},
            )
        )
        self.assertFalse(response.success)
        self.assertEqual("tool-missing", response.reason)

    def test_maps_open_timeout_to_navigation_failed(self):
        executor = FakeExecutor(
            responses=[
                {"success": False, "reason": "timeout", "data": {}},
            ]
        )
        tool = AgentBrowserTool(
            cli_command="agent-browser",
            executor=executor,
            cli_exists=True,
        )

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="collect homepage",
                payload={"target": "http://target.local"},
            )
        )

        self.assertFalse(response.success)
        self.assertEqual("navigation-failed", response.reason)
        self.assertIn("timeout", response.evidence)
        self.assertEqual(1, len(executor.calls))

    def test_returns_navigation_failed_when_open_command_fails(self):
        executor = FakeExecutor(
            responses=[
                {"success": False, "reason": "navigation-failed", "data": {}},
            ]
        )
        tool = AgentBrowserTool(
            cli_command="agent-browser",
            executor=executor,
            cli_exists=True,
        )

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="collect homepage",
                payload={"target": "http://target.local"},
            )
        )

        self.assertFalse(response.success)
        self.assertEqual("navigation-failed", response.reason)
        self.assertEqual(1, len(executor.calls))

    def test_maps_snapshot_timeout_to_command_failed(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Portal"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {"success": False, "reason": "timeout", "data": {}},
            ]
        )
        tool = AgentBrowserTool(
            cli_command="agent-browser",
            executor=executor,
            cli_exists=True,
        )

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="collect homepage",
                payload={"target": "http://target.local"},
            )
        )

        self.assertFalse(response.success)
        self.assertEqual("command-failed", response.reason)
        self.assertIn("timeout", response.evidence)

    def test_returns_command_failed_when_snapshot_command_fails(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Portal"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {"success": False, "reason": "command-failed", "data": {}},
            ]
        )
        tool = AgentBrowserTool(
            cli_command="agent-browser",
            executor=executor,
            cli_exists=True,
        )

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="collect homepage",
                payload={"target": "http://target.local"},
            )
        )

        self.assertFalse(response.success)
        self.assertEqual("command-failed", response.reason)

    def test_extracts_flag_and_same_origin_attack_surfaces(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Portal"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {
                    "success": True,
                    "data": {
                        "snapshot": "- link \"View\" [ref=e1]\\n- textbox \"id\" [ref=e2]"
                    },
                },
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "Welcome flag{demo-123}",
                            "links": [
                                {"href": "http://target.local/view?id=1", "text": "view"},
                                {"href": "http://evil.local/phish", "text": "offsite"},
                            ],
                            "forms": [
                                {"method": "get", "action": "/search", "inputs": ["id"]}
                            ],
                            "scripts": ["/static/app.js?sign=abc"],
                        }
                    },
                },
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Record"}},
                {"success": True, "data": {"url": "http://target.local/view?id=1"}},
                {"success": True, "data": {"snapshot": "- text \"record\" [ref=e3]"}},
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "still here",
                            "links": [],
                            "forms": [],
                            "scripts": [],
                        }
                    },
                },
            ]
        )
        tool = AgentBrowserTool(
            cli_command="agent-browser",
            executor=executor,
            cli_exists=True,
        )

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="collect homepage",
                payload={"target": "http://target.local"},
            )
        )

        self.assertTrue(response.success)
        self.assertEqual("flag{demo-123}", response.flag)
        self.assertIn("parameter-injection", response.attack_surfaces)
        self.assertIn("frontend-signature", response.attack_surfaces)
        self.assertIn("view?id=1", response.evidence)
        self.assertNotIn("evil.local", response.evidence)
        self.assertTrue(any(command[1] == "snapshot" for command, _ in executor.calls))

    def test_ignores_off_origin_parameter_links_for_attack_surface(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Landing"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {"success": True, "data": {"snapshot": "- link \"Offsite\" [ref=e1]"}},
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "hello world",
                            "links": [
                                {"href": "http://evil.local/view?id=1", "text": "offsite"}
                            ],
                            "forms": [],
                            "scripts": [],
                        }
                    },
                },
            ]
        )
        tool = AgentBrowserTool(
            cli_command="agent-browser",
            executor=executor,
            cli_exists=True,
        )

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="collect homepage",
                payload={"target": "http://target.local"},
            )
        )

        self.assertTrue(response.success)
        self.assertNotIn("parameter-injection", response.attack_surfaces)
        self.assertEqual(["homepage-no-entry"], response.attack_surfaces)

    def test_marks_homepage_no_entry_when_nothing_useful_is_found(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Landing"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {"success": True, "data": {"snapshot": "- text \"hello\" [ref=e1]"}},
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "hello world",
                            "links": [],
                            "forms": [],
                            "scripts": [],
                        }
                    },
                },
            ]
        )
        tool = AgentBrowserTool(
            cli_command="agent-browser",
            executor=executor,
            cli_exists=True,
        )

        response = tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="collect homepage",
                payload={"target": "http://target.local"},
            )
        )

        self.assertTrue(response.success)
        self.assertIsNone(response.flag)
        self.assertEqual(["homepage-no-entry"], response.attack_surfaces)
        self.assertEqual("", response.reason)


if __name__ == "__main__":
    unittest.main()
