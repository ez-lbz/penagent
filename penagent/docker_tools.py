from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
from typing import Callable
from uuid import uuid4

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


class DirsearchTool:
    def __init__(self, runner: DockerComposeRunner | Callable[[list[str], int], dict] | None = None, timeout_seconds: int = 90) -> None:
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
        artifact_path = _create_dirsearch_artifact_path()
        result = self._run(
            [
                "python3",
                "/opt/dirsearch/dirsearch.py",
                "-u",
                target,
                "-e",
                "php,html,js,txt,bak,zip",
                "-O",
                "json",
                "-o",
                f"/workspace/{artifact_path.as_posix()}",
                "--quiet-mode",
            ],
            self.timeout_seconds,
        )
        if not result.get("success"):
            return ToolResponse(
                False,
                result.get("stderr") or result.get("stdout") or "dirscan failed",
                reason=result.get("reason", "command-failed"),
            )

        urls = _extract_urls_from_json(_read_artifact_text(artifact_path))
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


def _extract_urls_from_json(stdout: str) -> list[str]:
    payload = _try_parse_json(stdout)
    if isinstance(payload, list):
        entries = payload
    elif isinstance(payload, dict):
        entries = payload.get("results", [])
    else:
        entries = []
    return [
        str(item.get("url", ""))
        for item in entries
        if isinstance(item, dict) and item.get("url")
    ]


def _try_parse_json(stdout: str) -> object:
    text = stdout.strip()
    if not text:
        return []
    for candidate in (text, _extract_json_slice(text)):
        if not candidate:
            continue
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            continue
    return []


def _extract_json_slice(text: str) -> str:
    starts = [index for index in (text.find("["), text.find("{")) if index >= 0]
    if not starts:
        return ""
    start = min(starts)
    closing = "]" if text[start] == "[" else "}"
    end = text.rfind(closing)
    if end < start:
        return ""
    return text[start : end + 1]


def _create_dirsearch_artifact_path() -> Path:
    artifacts_dir = Path(".artifacts")
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    return artifacts_dir / f"dirsearch-{uuid4().hex}.json"


def _read_artifact_text(path: Path) -> str:
    if not path.exists():
        return ""
    try:
        return path.read_text(encoding="utf-8")
    finally:
        path.unlink(missing_ok=True)
