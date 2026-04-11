import subprocess
from pathlib import Path
import unittest
from unittest.mock import patch

from penagent.docker_tools import DockerComposeRunner, DirsearchTool, SqlmapTool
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
        fake_executor = FakeRunner([
            {"returncode": 0, "stdout": "ok", "stderr": ""}
        ])
        runner = DockerComposeRunner(executor=fake_executor)

        result = runner.execute(["python3", "/opt/dirsearch/dirsearch.py", "--help"], timeout_seconds=12)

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
                "python3",
                "/opt/dirsearch/dirsearch.py",
                "--help",
            ],
            fake_executor.calls[0]["command"],
        )
        self.assertEqual(12, fake_executor.calls[0]["timeout_seconds"])

    def test_execute_returns_timeout_contract(self):
        timeout = subprocess.TimeoutExpired(cmd=["docker"], timeout=20, stderr="timed out")
        runner = DockerComposeRunner(executor=FakeRunner([timeout]))

        result = runner.execute(["python3", "/opt/dirsearch/dirsearch.py", "--help"], timeout_seconds=20)

        self.assertFalse(result["success"])
        self.assertEqual("timeout", result["reason"])


class DirsearchToolTests(unittest.TestCase):
    def test_dirscan_maps_paths_found_to_tool_response(self):
        artifact_path = Path(".artifacts/dirsearch-test.json")
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_text(
            '[{"status":200,"url":"http://target.local/admin/"},{"status":301,"url":"http://target.local/api/"}]',
            encoding="utf-8",
        )
        tool = DirsearchTool(runner=FakeRunner([{"success": True, "stdout": ""}]))

        with patch("penagent.docker_tools._create_dirsearch_artifact_path", return_value=artifact_path):
            response = tool.execute(ActionRequest(
                tool_name="dirscan",
                scenario="attack:homepage-no-entry",
                objective="expand surface",
                payload={"target": "http://target.local"},
            ))

        self.assertFalse(response.success)
        self.assertEqual("paths-found", response.reason)
        self.assertIn("/admin/", response.evidence)
        self.assertIn("/api/", response.evidence)
        self.assertFalse(artifact_path.exists())

    def test_dirscan_maps_empty_result(self):
        artifact_path = Path(".artifacts/dirsearch-empty.json")
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_text("[]", encoding="utf-8")
        tool = DirsearchTool(runner=FakeRunner([{"success": True, "stdout": ""}]))

        with patch("penagent.docker_tools._create_dirsearch_artifact_path", return_value=artifact_path):
            response = tool.execute(ActionRequest(
                tool_name="dirscan",
                scenario="attack:homepage-no-entry",
                objective="expand surface",
                payload={"target": "http://target.local"},
            ))

        self.assertFalse(response.success)
        self.assertEqual("empty-result", response.reason)
        self.assertFalse(artifact_path.exists())

    def test_dirscan_uses_dirsearch_runtime_command(self):
        runner = FakeRunner([
            {"success": True, "stdout": ""}
        ])
        tool = DirsearchTool(runner=runner, timeout_seconds=33)

        with patch(
            "penagent.docker_tools._create_dirsearch_artifact_path",
            return_value=Path(".artifacts/dirsearch-command.json"),
        ), patch("penagent.docker_tools._read_artifact_text", return_value="[]"):
            tool.execute(ActionRequest(
                tool_name="dirscan",
                scenario="attack:homepage-no-entry",
                objective="expand surface",
                payload={"target": "http://target.local"},
            ))

        self.assertEqual(
            [
                "python3",
                "/opt/dirsearch/dirsearch.py",
                "-u",
                "http://target.local",
                "-e",
                "php,html,js,txt,bak,zip",
                "-O",
                "json",
                "-o",
                "/workspace/.artifacts/dirsearch-command.json",
                "--quiet-mode",
            ],
            runner.calls[0]["command"],
        )
        self.assertEqual(33, runner.calls[0]["timeout_seconds"])


class SqlmapToolTests(unittest.TestCase):
    def test_sqlmap_extracts_flag_from_stdout(self):
        tool = SqlmapTool(
            runner=FakeRunner([
                {"success": True, "stdout": "got proof flag{demo}"}
            ])
        )

        response = tool.execute(ActionRequest(
            tool_name="sqlmap",
            scenario="attack:parameter-injection",
            objective="extract flag",
            payload={"target": "http://target.local?id=1"},
        ))

        self.assertTrue(response.success)
        self.assertEqual("flag{demo}", response.flag)

    def test_sqlmap_returns_command_failed_contract(self):
        tool = SqlmapTool(
            runner=FakeRunner([
                {"success": False, "reason": "command-failed", "stderr": "sqlmap crashed"}
            ])
        )

        response = tool.execute(ActionRequest(
            tool_name="sqlmap",
            scenario="attack:parameter-injection",
            objective="extract flag",
            payload={"target": "http://target.local?id=1"},
        ))

        self.assertFalse(response.success)
        self.assertEqual("command-failed", response.reason)


if __name__ == "__main__":
    unittest.main()
