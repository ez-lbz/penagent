from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Callable
from uuid import uuid4

from penagent.models import ActionRequest, ToolResponse

FLAG_PATTERN = re.compile(r"flag\{[^{}\r\n]{1,200}\}", re.IGNORECASE)


class DockerComposeRunner:
    def __init__(self, executor: Callable[[list[str], int], dict] | None = None) -> None:
        self.executor = executor or self._run_command
        self._compose_bootstrapped = False

    def execute(self, command: list[str], timeout_seconds: int) -> dict:
        try:
            self._ensure_compose_ready(timeout_seconds)
        except FileNotFoundError as error:
            return {"success": False, "reason": "tool-missing", "stderr": str(error)}
        except subprocess.TimeoutExpired as error:
            stderr = error.stderr if isinstance(error.stderr, str) else str(error)
            return {"success": False, "reason": "timeout", "stderr": stderr}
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

        if self._should_recover_oci(result):
            self._restart_compose(timeout_seconds)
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

    def _ensure_compose_ready(self, timeout_seconds: int) -> None:
        if self._compose_bootstrapped:
            return
        self._restart_compose(timeout_seconds)
        self._compose_bootstrapped = True

    def _restart_compose(self, timeout_seconds: int) -> None:
        compose_command = [
            "docker",
            "compose",
            "-f",
            "docker/docker-compose.yml",
            "up",
            "-d",
            "--build",
        ]
        self.executor(compose_command, max(timeout_seconds, 120))

    def _should_recover_oci(self, result: dict) -> bool:
        if result.get("returncode", 0) == 0:
            return False
        stderr = str(result.get("stderr", "") or "")
        stdout = str(result.get("stdout", "") or "")
        combined = f"{stderr}\n{stdout}".lower()
        return "oci runtime exec failed" in combined or "current working directory is outside of container mount namespace root" in combined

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


class KaliShellTool:
    def __init__(self, runner: DockerComposeRunner | Callable[[list[str], int], dict] | None = None, timeout_seconds: int = 120) -> None:
        self.name = "kali_shell"
        if runner is None:
            self._run = DockerComposeRunner().execute
        elif hasattr(runner, "execute"):
            self._run = runner.execute
        else:
            self._run = runner
        self.timeout_seconds = timeout_seconds

    def execute(self, request: ActionRequest) -> ToolResponse:
        if request.scenario == "attack:run-shell-recon":
            return self._execute_staged_recon(request)
        command_text = str(request.payload.get("command") or "").strip()
        if not command_text:
            return ToolResponse(False, evidence="missing shell command", reason="request-failed")
        timeout = _coerce_int(request.payload.get("timeout_seconds"), self.timeout_seconds)
        result = self._run(["/bin/bash", "-lc", command_text], timeout)
        if not result.get("success"):
            evidence = result.get("stderr") or result.get("stdout") or "shell command failed"
            return ToolResponse(False, evidence=evidence, reason=result.get("reason", "command-failed"))

        stdout = str(result.get("stdout") or "")
        stderr = str(result.get("stderr") or "")
        combined = "\n".join(part for part in (stdout, stderr) if part).strip()
        flag_match = FLAG_PATTERN.search(combined)
        return ToolResponse(
            success=True,
            evidence=_summarize_shell_output(command_text, stdout, stderr),
            flag=flag_match.group(0) if flag_match else None,
            reason="",
            findings=[],
        )

    def _execute_staged_recon(self, request: ActionRequest) -> ToolResponse:
        target = str(request.payload.get("target") or "").strip()
        if not target:
            return ToolResponse(False, evidence="missing target url", reason="request-failed")
        timeout = _coerce_int(request.payload.get("timeout_seconds"), self.timeout_seconds)
        stages = _build_shell_recon_stages(target)
        outputs: list[dict[str, object]] = []
        for stage in stages:
            result = self._run(["/bin/bash", "-lc", str(stage["command"])], timeout)
            outputs.append({"stage": stage["name"], "result": result, "command": stage["command"]})
        successes = [item for item in outputs if item["result"].get("success")]
        if not successes:
            evidence = " | ".join(
                f"stage={item['stage']} {item['result'].get('stderr') or item['result'].get('stdout') or item['result'].get('reason') or 'failed'}"
                for item in outputs[:3]
            )
            return ToolResponse(False, evidence=evidence, reason="command-failed")

        evidence_parts: list[str] = []
        flag = None
        for item in successes:
            stdout = str(item["result"].get("stdout") or "")
            stderr = str(item["result"].get("stderr") or "")
            command = str(item["command"])
            evidence_parts.append(f"stage={item['stage']} {_summarize_shell_output(command, stdout, stderr)}")
            combined = "\n".join(part for part in (stdout, stderr) if part)
            match = FLAG_PATTERN.search(combined)
            if match and flag is None:
                flag = match.group(0)
        return ToolResponse(True, evidence=" | ".join(evidence_parts[:4]), flag=flag, findings=[])


class PythonPocTool:
    def __init__(self, runner: DockerComposeRunner | Callable[[list[str], int], dict] | None = None, timeout_seconds: int = 120) -> None:
        self.name = "python_poc"
        if runner is None:
            self._run = DockerComposeRunner().execute
        elif hasattr(runner, "execute"):
            self._run = runner.execute
        else:
            self._run = runner
        self.timeout_seconds = timeout_seconds

    def execute(self, request: ActionRequest) -> ToolResponse:
        code = str(request.payload.get("code") or "")
        if not code.strip():
            return ToolResponse(False, evidence="missing python code", reason="request-failed")
        timeout = _coerce_int(request.payload.get("timeout_seconds"), self.timeout_seconds)
        script_path = _create_python_artifact_path()
        script_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.write_text(code, encoding="utf-8")
        try:
            result = self._run(["python3", f"/workspace/{script_path.as_posix()}"], timeout)
        finally:
            script_path.unlink(missing_ok=True)

        if not result.get("success"):
            evidence = result.get("stderr") or result.get("stdout") or "python execution failed"
            return ToolResponse(False, evidence=evidence, reason=result.get("reason", "command-failed"))

        stdout = str(result.get("stdout") or "")
        stderr = str(result.get("stderr") or "")
        combined = "\n".join(part for part in (stdout, stderr) if part).strip()
        flag_match = FLAG_PATTERN.search(combined)
        return ToolResponse(
            success=True,
            evidence=_summarize_shell_output("python3", stdout, stderr),
            flag=flag_match.group(0) if flag_match else None,
            reason="",
            findings=[],
        )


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


def _create_python_artifact_path() -> Path:
    artifacts_dir = Path(".artifacts")
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    return artifacts_dir / f"python-poc-{uuid4().hex}.py"


def _summarize_shell_output(command_text: str, stdout: str, stderr: str, limit: int = 220) -> str:
    body = stdout.strip() or stderr.strip()
    normalized = " ".join(body.split())
    if len(normalized) > limit:
        normalized = normalized[: limit - 3] + "..."
    return f"command={command_text} output={normalized}".strip()


def _coerce_int(value: object, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _build_shell_recon_stages(target: str) -> list[dict[str, str]]:
    normalized = target.rstrip("/")
    return [
        {"name": "fingerprint", "command": f"whatweb {normalized}"},
        {"name": "headers", "command": f"curl -isk {normalized}"},
        {
            "name": "content_fuzz",
            "command": (
                "WORDLIST=''; "
                "for CANDIDATE in /usr/share/wordlists/dirb/common.txt /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt /usr/share/wordlists/rockyou.txt; do "
                "if [ -f \"$CANDIDATE\" ]; then WORDLIST=\"$CANDIDATE\"; break; fi; "
                "done; "
                f"if [ -n \"$WORDLIST\" ]; then ffuf -u {normalized}/FUZZ -w \"$WORDLIST\" -mc all -fc 404 ; else echo 'ffuf wordlist unavailable'; fi"
            ),
        },
    ]

