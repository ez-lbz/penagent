from __future__ import annotations

import json
import re
import subprocess
from typing import Callable

from penagent.models import ActionRequest, ToolResponse

FLAG_PATTERN = re.compile(r"flag\{[^{}\r\n]{1,200}\}", re.IGNORECASE)


class DockerComposeRunner:
    def __init__(self, executor: Callable[[list[str], int], dict] | None = None) -> None:
        self.executor = executor or self._run_command

    def execute(self, command: list[str], timeout_seconds: int) -> dict:
        full_command = [
            "docker",
            "compose",
            "-f",
            "docker/docker-compose.yml",
            "exec",
            "-T",
            "-w",
            "/workspace",
            "kali-toolbox",
            *command,
        ]
        try:
            result = self.executor(full_command, timeout_seconds)
        except FileNotFoundError as error:
            return {"success": False, "reason": "tool-missing", "stderr": str(error)}
        except subprocess.TimeoutExpired as error:
            stderr = error.stderr if isinstance(error.stderr, str) else str(error)
            return {"success": False, "reason": "timeout", "stderr": stderr}

        if result.get("returncode", 1) != 0:
            return {
                "success": False,
                "reason": result.get("reason", "command-failed"),
                "stdout": result.get("stdout", ""),
                "stderr": result.get("stderr", ""),
            }
        return {
            "success": True,
            "stdout": result.get("stdout", ""),
            "stderr": result.get("stderr", ""),
        }

    def _run_command(self, command: list[str], timeout_seconds: int) -> dict:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        return {
            "returncode": completed.returncode,
            "stdout": completed.stdout or "",
            "stderr": completed.stderr or "",
        }


class FfufDirscanTool:
    def __init__(self, runner: DockerComposeRunner | Callable[[list[str], int], dict] | None = None, timeout_seconds: int = 60) -> None:
        self.name = "dirscan"
        if runner is None:
            self._run = DockerComposeRunner().execute
        elif hasattr(runner, "execute"):
            self._run = runner.execute
        else:
            self._run = runner
        self.timeout_seconds = timeout_seconds

    def execute(self, request: ActionRequest) -> ToolResponse:
        target = request.payload.get("target", "").strip()
        result = self._run(
            [
                "ffuf",
                "-u",
                f"{target.rstrip('/')}/FUZZ",
                "-w",
                "/usr/share/wordlists/dirb/common.txt",
                "-of",
                "json",
                "-o",
                "/tmp/ffuf.json",
                "-mc",
                "all",
            ],
            self.timeout_seconds,
        )
        if not result.get("success"):
            return ToolResponse(
                False,
                result.get("stderr") or result.get("stdout") or "dirscan failed",
                reason=result.get("reason", "command-failed"),
            )

        stdout = result.get("stdout", "").strip()
        try:
            payload = json.loads(stdout) if stdout else {"results": []}
        except json.JSONDecodeError:
            payload = {"results": []}

        results = payload.get("results", []) if isinstance(payload, dict) else []
        urls = [str(item.get("url", "")) for item in results if isinstance(item, dict) and item.get("url")]
        if urls:
            return ToolResponse(False, evidence=", ".join(urls), reason="paths-found")
        return ToolResponse(False, evidence="dirscan found no useful paths", reason="empty-result")


class SqlmapTool:
    def __init__(self, runner: DockerComposeRunner | Callable[[list[str], int], dict] | None = None, timeout_seconds: int = 120) -> None:
        self.name = "sqlmap"
        if runner is None:
            self._run = DockerComposeRunner().execute
        elif hasattr(runner, "execute"):
            self._run = runner.execute
        else:
            self._run = runner
        self.timeout_seconds = timeout_seconds

    def execute(self, request: ActionRequest) -> ToolResponse:
        target = request.payload.get("target", "").strip()
        result = self._run(
            [
                "sqlmap",
                "-u",
                target,
                "--batch",
                "--threads",
                "1",
                "--level",
                "1",
                "--risk",
                "1",
            ],
            self.timeout_seconds,
        )
        if not result.get("success"):
            return ToolResponse(
                False,
                result.get("stderr") or result.get("stdout") or "sqlmap failed",
                reason=result.get("reason", "command-failed"),
            )

        stdout = result.get("stdout", "")
        flag_match = FLAG_PATTERN.search(stdout)
        if flag_match:
            return ToolResponse(True, evidence="sqlmap extracted flag", flag=flag_match.group(0))
        if stdout.strip():
            return ToolResponse(True, evidence=stdout.strip()[:200])
        return ToolResponse(False, evidence="sqlmap found no useful result", reason="empty-result")
