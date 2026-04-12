import subprocess
import unittest
from unittest.mock import patch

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

    def test_failure_evidence_includes_stderr_and_stdout_diagnostics(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Portal"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {
                    "success": False,
                    "reason": "command-failed",
                    "stderr": "snapshot broke",
                    "stdout": "partial dom",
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

        self.assertFalse(response.success)
        self.assertEqual("command-failed", response.reason)
        self.assertIn("snapshot broke", response.evidence)
        self.assertIn("partial dom", response.evidence)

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

    def test_returns_command_failed_when_eval_result_is_malformed(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Portal"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {"success": True, "data": {"snapshot": "- text \"hello\" [ref=e1]"}},
                {"success": True, "data": {"result": "not-a-dict"}},
            ]
        )
        tool = AgentBrowserTool(
            cli_command="agent-browser",
            executor=executor,
            cli_exists=True,
        )

        try:
            response = tool.execute(
                ActionRequest(
                    tool_name="browser",
                    scenario="recon:homepage",
                    objective="collect homepage",
                    payload={"target": "http://target.local"},
                )
            )
        except Exception as error:
            self.fail(f"execute should not raise on malformed eval result: {type(error).__name__}: {error}")

        self.assertFalse(response.success)
        self.assertEqual("command-failed", response.reason)

    def test_tolerates_non_list_probe_collections(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Portal"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {"success": True, "data": {"snapshot": "- text \"hello\" [ref=e1]"}},
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "hello world",
                            "links": None,
                            "forms": "not-a-list",
                            "scripts": {"src": "/static/app.js"},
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

        try:
            response = tool.execute(
                ActionRequest(
                    tool_name="browser",
                    scenario="recon:homepage",
                    objective="collect homepage",
                    payload={"target": "http://target.local"},
                )
            )
        except Exception as error:
            self.fail(f"execute should not raise on dirty probe collections: {type(error).__name__}: {error}")

        self.assertTrue(response.success)
        self.assertEqual(["homepage-no-entry"], response.attack_surfaces)

    def test_tolerates_dirty_probe_items_and_keeps_valid_link(self):
        executor = FakeExecutor(
            responses=[
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Portal"}},
                {"success": True, "data": {"url": "http://target.local/"}},
                {"success": True, "data": {"snapshot": "- link \"View\" [ref=e1]"}},
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "hello world",
                            "links": [
                                None,
                                {"href": "http://target.local/view?id=2", "text": "view"},
                                7,
                            ],
                            "forms": [
                                None,
                                {"method": "post", "action": "/submit", "inputs": "id"},
                            ],
                            "scripts": [
                                None,
                                {"src": "/static/app.js?token=abc"},
                            ],
                        }
                    },
                },
                {"success": True, "data": {}},
                {"success": True, "data": {"title": "Record"}},
                {"success": True, "data": {"url": "http://target.local/view?id=2"}},
                {"success": True, "data": {"snapshot": "- text \"record\" [ref=e2]"}},
                {
                    "success": True,
                    "data": {
                        "result": {
                            "body_text": "record page",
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

        try:
            response = tool.execute(
                ActionRequest(
                    tool_name="browser",
                    scenario="recon:homepage",
                    objective="collect homepage",
                    payload={"target": "http://target.local"},
                )
            )
        except Exception as error:
            self.fail(f"execute should not raise on dirty probe items: {type(error).__name__}: {error}")

        self.assertTrue(response.success)
        self.assertIn("parameter-injection", response.attack_surfaces)
        self.assertIn("frontend-signature", response.attack_surfaces)
        self.assertIn("view?id=2", response.evidence)


class RunCommandTests(unittest.TestCase):
    def test_run_command_rejects_non_json_stdout_for_json_commands(self):
        tool = AgentBrowserTool()
        completed = subprocess.CompletedProcess(
            args=["agent-browser", "eval", "--json"],
            returncode=0,
            stdout="plain text output",
            stderr="",
        )

        with patch("subprocess.run", return_value=completed):
            result = tool._run_command(["agent-browser", "eval", "--json"], timeout_seconds=5)

        self.assertFalse(result["success"])
        self.assertEqual("command-failed", result["reason"])
        self.assertIn("plain text output", result["stdout"])

    def test_run_command_returns_timeout_contract(self):
        tool = AgentBrowserTool()
        timeout_error = subprocess.TimeoutExpired(cmd=["agent-browser"], timeout=5, stderr="cli timeout")

        with patch("subprocess.run", side_effect=timeout_error):
            result = tool._run_command(["agent-browser", "open"], timeout_seconds=5)

        self.assertFalse(result["success"])
        self.assertEqual("timeout", result["reason"])
        self.assertIn("cli timeout", result["stderr"])

    def test_run_command_returns_command_failed_contract(self):
        tool = AgentBrowserTool()
        completed = subprocess.CompletedProcess(
            args=["agent-browser", "snapshot"],
            returncode=2,
            stdout="partial output",
            stderr="broken",
        )

        with patch("subprocess.run", return_value=completed):
            result = tool._run_command(["agent-browser", "snapshot"], timeout_seconds=5)

        self.assertFalse(result["success"])
        self.assertEqual("command-failed", result["reason"])
        self.assertEqual("partial output", result["stdout"])
        self.assertEqual("broken", result["stderr"])

    def test_run_command_wraps_non_json_stdout_as_raw(self):
        tool = AgentBrowserTool()
        completed = subprocess.CompletedProcess(
            args=["agent-browser", "eval"],
            returncode=0,
            stdout="plain text output",
            stderr="",
        )

        with patch("subprocess.run", return_value=completed):
            result = tool._run_command(["agent-browser", "eval"], timeout_seconds=5)

        self.assertEqual({"success": True, "data": {"raw": "plain text output"}}, result)

    def test_execute_rejects_invalid_json_stdout_from_json_command(self):
        tool = AgentBrowserTool(cli_exists=True, browser_args="")
        responses = [
            subprocess.CompletedProcess(
                args=["agent-browser", "open", "http://target.local", "--json"],
                returncode=0,
                stdout="not json",
                stderr="",
            )
        ]

        with patch("subprocess.run", side_effect=responses):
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
        self.assertIn("not json", response.evidence)

    def test_appends_default_browser_args_to_open_command(self):
        executor = FakeExecutor(
            responses=[
                {"success": False, "reason": "navigation-failed", "data": {}},
            ]
        )
        tool = AgentBrowserTool(cli_command="agent-browser", executor=executor, cli_exists=True)

        tool.execute(
            ActionRequest(
                tool_name="browser",
                scenario="recon:homepage",
                objective="collect homepage",
                payload={"target": "http://target.local"},
            )
        )

        command, _ = executor.calls[0]
        self.assertEqual("--args", command[-2])
        self.assertIn("--no-sandbox", command[-1])
        self.assertNotIn("--disable-dev-shm-usage", command[-1])


if __name__ == "__main__":
    unittest.main()
