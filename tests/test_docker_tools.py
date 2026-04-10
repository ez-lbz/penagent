import subprocess
import unittest

from penagent.docker_tools import DockerComposeRunner, FfufDirscanTool, SqlmapTool
from penagent.models import ActionRequest


class FakeRunner:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, command, timeout_seconds):
        self.calls.append({"command": command, "timeout_seconds": timeout_seconds})
        if not self.responses:
            raise AssertionError("unexpected docker command")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class DockerComposeRunnerTests(unittest.TestCase):
    def test_execute_uses_docker_compose_exec_t_kali_toolbox(self):
        fake_executor = FakeRunner(
            [
                {
                    "returncode": 0,
                    "stdout": "ok",
                    "stderr": "",
                }
            ]
        )
        runner = DockerComposeRunner(executor=fake_executor)

        result = runner.execute(["ffuf", "-V"], timeout_seconds=12)

        self.assertTrue(result["success"])
        self.assertEqual(
            [
                "docker",
                "compose",
                "-f",
                "docker/docker-compose.yml",
                "exec",
                "-T",
                "-w",
                "/workspace",
                "kali-toolbox",
                "ffuf",
                "-V",
            ],
            fake_executor.calls[0]["command"],
        )
        self.assertEqual(12, fake_executor.calls[0]["timeout_seconds"])

    def test_execute_returns_timeout_contract(self):
        timeout = subprocess.TimeoutExpired(cmd=["docker"], timeout=20, stderr="timed out")
        runner = DockerComposeRunner(executor=FakeRunner([timeout]))

        result = runner.execute(["ffuf", "-V"], timeout_seconds=20)

        self.assertFalse(result["success"])
        self.assertEqual("timeout", result["reason"])


class FfufDirscanToolTests(unittest.TestCase):
    def test_dirscan_maps_paths_found_to_tool_response(self):
        tool = FfufDirscanTool(
            runner=FakeRunner(
                [
                    {
                        "success": True,
                        "stdout": '{"results":[{"url":"http://target.local/admin"},{"url":"http://target.local/api"}]}'
                    }
                ]
            )
        )

        response = tool.execute(
            ActionRequest(
                tool_name="dirscan",
                scenario="attack:homepage-no-entry",
                objective="扩展攻击面",
                payload={"target": "http://target.local"},
            )
        )

        self.assertFalse(response.success)
        self.assertEqual("paths-found", response.reason)
        self.assertIn("/admin", response.evidence)
        self.assertIn("/api", response.evidence)

    def test_dirscan_maps_empty_result(self):
        tool = FfufDirscanTool(
            runner=FakeRunner(
                [
                    {
                        "success": True,
                        "stdout": '{"results":[]}'
                    }
                ]
            )
        )

        response = tool.execute(
            ActionRequest(
                tool_name="dirscan",
                scenario="attack:homepage-no-entry",
                objective="扩展攻击面",
                payload={"target": "http://target.local"},
            )
        )

        self.assertFalse(response.success)
        self.assertEqual("empty-result", response.reason)


class SqlmapToolTests(unittest.TestCase):
    def test_sqlmap_extracts_flag_from_stdout(self):
        tool = SqlmapTool(
            runner=FakeRunner(
                [
                    {
                        "success": True,
                        "stdout": "got proof flag{demo}",
                    }
                ]
            )
        )

        response = tool.execute(
            ActionRequest(
                tool_name="sqlmap",
                scenario="attack:parameter-injection",
                objective="验证注入并尝试获取 flag",
                payload={"target": "http://target.local?id=1"},
            )
        )

        self.assertTrue(response.success)
        self.assertEqual("flag{demo}", response.flag)

    def test_sqlmap_returns_command_failed_contract(self):
        tool = SqlmapTool(
            runner=FakeRunner(
                [
                    {
                        "success": False,
                        "reason": "command-failed",
                        "stderr": "sqlmap crashed",
                    }
                ]
            )
        )

        response = tool.execute(
            ActionRequest(
                tool_name="sqlmap",
                scenario="attack:parameter-injection",
                objective="验证注入并尝试获取 flag",
                payload={"target": "http://target.local?id=1"},
            )
        )

        self.assertFalse(response.success)
        self.assertEqual("command-failed", response.reason)


if __name__ == "__main__":
    unittest.main()
