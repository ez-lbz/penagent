from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlparse

from penagent.models import ActionRequest, ToolResponse

FLAG_PATTERN = re.compile(r"flag\{[^{}\r\n]{1,200}\}", re.IGNORECASE)
SUSPICIOUS_PATH_KEYWORDS = ("flag", "admin", "debug", "test", "api", "source")
JS_PAGE_PROBE = """
(() => ({
  body_text: document.body?.innerText ?? '',
  links: Array.from(document.links).map((link) => ({
    href: link.href,
    text: (link.innerText || link.textContent || '').trim(),
  })),
  forms: Array.from(document.forms).map((form) => ({
    method: (form.method || 'get').toLowerCase(),
    action: form.action || '',
    inputs: Array.from(form.elements).map((element) => element.name || element.id || element.type || ''),
  })),
  scripts: Array.from(document.scripts).map((script) => script.src || script.textContent || ''),
}))()
""".strip()


@dataclass(slots=True)
class PageSnapshot:
    title: str
    url: str
    snapshot: str
    body_text: str
    links: list[dict[str, str]]
    forms: list[dict[str, object]]
    scripts: list[str]


@dataclass(slots=True)
class BrowserCommandFailure(Exception):
    reason: str
    evidence: str


class AgentBrowserTool:
    def __init__(
        self,
        cli_command: str = "agent-browser",
        executor: Callable[[list[str], int], dict] | None = None,
        cli_exists: bool | None = None,
        max_pages: int = 5,
        command_timeout_seconds: int = 20,
        browser_args: str | None = None,
    ) -> None:
        self.name = "browser"
        self.cli_command = cli_command
        self.executor = executor or self._run_command
        self.cli_exists = cli_exists
        self.max_pages = max_pages
        self.command_timeout_seconds = command_timeout_seconds
        self.browser_args = browser_args if browser_args is not None else _default_browser_args()

    def execute(self, request: ActionRequest) -> ToolResponse:
        target = request.payload.get("target", "").strip()
        if not target:
            return ToolResponse(
                success=False,
                evidence="missing target url",
                reason="navigation-failed",
            )
        if not self._cli_exists():
            return ToolResponse(
                success=False,
                evidence=f"agent-browser CLI not found: {self.cli_command}",
                reason="tool-missing",
            )

        try:
            first_page = self._collect_page(target)
            pages = [first_page]
            for link in self._select_follow_up_links(target, first_page)[: self.max_pages - 1]:
                pages.append(self._collect_page(link))
            combined_text = "\n".join(
                f"{page.title}\n{page.body_text}\n{page.snapshot}" for page in pages
            )
            flag_match = FLAG_PATTERN.search(combined_text)
            evidence = self._build_evidence(first_page, pages)
            fingerprint_tags = self._detect_fingerprint_tags(pages)
            attack_surfaces = self._detect_attack_surfaces(pages)
        except BrowserCommandFailure as failure:
            return ToolResponse(
                success=False,
                evidence=failure.evidence,
                reason=failure.reason,
            )
        except Exception as error:
            return ToolResponse(
                success=False,
                evidence=self._build_unexpected_failure_evidence(error),
                reason="command-failed",
            )

        return ToolResponse(
            success=True,
            evidence=evidence,
            flag=flag_match.group(0) if flag_match else None,
            reason="",
            fingerprint_tags=fingerprint_tags,
            attack_surfaces=attack_surfaces,
        )

    def _cli_exists(self) -> bool:
        if self.cli_exists is not None:
            return self.cli_exists
        return shutil.which(self.cli_command) is not None

    def _collect_page(self, url: str) -> PageSnapshot:
        try:
            self._execute_browser_command(
                self._with_browser_args([self.cli_command, "open", url, "--json"]),
                failure_reason="navigation-failed",
            )
            title_data = self._result_data(
                self._execute_browser_command(
                    self._with_browser_args([self.cli_command, "get", "title", "--json"]),
                    failure_reason="command-failed",
                )
            )
            url_data = self._result_data(
                self._execute_browser_command(
                    self._with_browser_args([self.cli_command, "get", "url", "--json"]),
                    failure_reason="command-failed",
                )
            )
            snapshot_data = self._result_data(
                self._execute_browser_command(
                    self._with_browser_args([self.cli_command, "snapshot", "-i", "-c", "-d", "5", "--json"]),
                    failure_reason="command-failed",
                )
            )
            eval_data = self._result_data(
                self._execute_browser_command(
                    self._with_browser_args([self.cli_command, "eval", JS_PAGE_PROBE, "--json"]),
                    failure_reason="command-failed",
                )
            )

            probe_result = eval_data.get("result", {})
            if not isinstance(probe_result, dict):
                raise BrowserCommandFailure(
                    reason="command-failed",
                    evidence=(
                        "browser response parse failed: "
                        f"eval.result={self._summarize_text(probe_result)}"
                    ),
                )

            return PageSnapshot(
                title=self._coerce_text(title_data.get("title")),
                url=self._coerce_text(url_data.get("url")) or url,
                snapshot=self._coerce_text(snapshot_data.get("snapshot")),
                body_text=self._coerce_text(probe_result.get("body_text")),
                links=self._normalize_links(probe_result.get("links")),
                forms=self._normalize_forms(probe_result.get("forms")),
                scripts=self._normalize_scripts(probe_result.get("scripts")),
            )
        except BrowserCommandFailure:
            raise
        except Exception as error:
            raise BrowserCommandFailure(
                reason="command-failed",
                evidence=self._build_unexpected_failure_evidence(error),
            ) from error

    def _with_browser_args(self, command: list[str]) -> list[str]:
        if not self.browser_args.strip():
            return command
        return [*command, "--args", self.browser_args]

    def _execute_browser_command(
        self,
        command: list[str],
        failure_reason: str,
    ) -> dict:
        try:
            result = self.executor(command, self.command_timeout_seconds)
        except Exception as error:
            evidence = self._build_failure_evidence(
                command,
                {
                    "reason": "executor-exception",
                    "error": f"{type(error).__name__}: {error}",
                },
            )
            raise BrowserCommandFailure(reason=failure_reason, evidence=evidence) from error

        if not isinstance(result, dict):
            result = {
                "success": False,
                "reason": "invalid-response",
                "error": f"executor returned {type(result).__name__}",
            }

        if result.get("success"):
            return result

        evidence = self._build_failure_evidence(command, result)
        raise BrowserCommandFailure(reason=failure_reason, evidence=evidence)

    def _build_failure_evidence(self, command: list[str], result: dict) -> str:
        details: list[str] = []
        for key in ("reason", "message", "error"):
            value = result.get(key)
            if value:
                details.append(str(value))
        for key in ("stderr", "stdout"):
            value = self._summarize_text(result.get(key))
            if value:
                details.append(f"{key}={value}")
        data = result.get("data")
        if data:
            details.append(f"data={self._summarize_text(data)}")

        detail_text = " | ".join(details)
        prefix = f"browser command failed: {' '.join(command[1:3])}"
        if detail_text:
            return f"{prefix} {detail_text}".strip()
        return prefix

    def _build_unexpected_failure_evidence(self, error: Exception) -> str:
        return f"browser response parse failed: {type(error).__name__}: {error}"

    def _result_data(self, result: dict) -> dict:
        data = result.get("data")
        if isinstance(data, dict):
            return data
        return {}

    def _coerce_text(self, value: object) -> str:
        if value is None:
            return ""
        return str(value)

    def _normalize_links(self, value: object) -> list[dict[str, str]]:
        if not isinstance(value, list):
            return []

        normalized: list[dict[str, str]] = []
        for item in value:
            if isinstance(item, dict):
                normalized.append(
                    {
                        "href": self._coerce_text(item.get("href")),
                        "text": self._coerce_text(item.get("text")),
                    }
                )
            elif isinstance(item, str):
                normalized.append({"href": item, "text": ""})
        return normalized

    def _normalize_forms(self, value: object) -> list[dict[str, object]]:
        if not isinstance(value, list):
            return []

        normalized: list[dict[str, object]] = []
        for item in value:
            if not isinstance(item, dict):
                continue

            inputs = item.get("inputs")
            if isinstance(inputs, list):
                normalized_inputs = [self._coerce_text(entry) for entry in inputs if entry is not None]
            elif inputs is None:
                normalized_inputs = []
            else:
                normalized_inputs = [self._coerce_text(inputs)]

            normalized.append(
                {
                    "method": self._coerce_text(item.get("method")).lower(),
                    "action": self._coerce_text(item.get("action")),
                    "inputs": normalized_inputs,
                }
            )
        return normalized

    def _normalize_scripts(self, value: object) -> list[str]:
        if not isinstance(value, list):
            return []

        normalized: list[str] = []
        for item in value:
            if item is None:
                continue
            if isinstance(item, dict):
                script_value = item.get("src") or item.get("text") or item.get("content")
                if script_value:
                    normalized.append(self._coerce_text(script_value))
                continue
            normalized.append(self._coerce_text(item))
        return normalized

    def _summarize_text(self, value: object, limit: int = 160) -> str:
        text = self._coerce_text(value).strip()
        if not text:
            return ""
        text = re.sub(r"\s+", " ", text)
        if len(text) <= limit:
            return text
        return f"{text[:limit - 3]}..."

    def _select_follow_up_links(self, target: str, page: PageSnapshot) -> list[str]:
        selected: list[str] = []
        for item in page.links:
            href = urljoin(page.url, str(item.get("href", "")))
            if not href or not self._is_same_origin(target, href):
                continue
            if "?" in href or any(keyword in href.lower() for keyword in SUSPICIOUS_PATH_KEYWORDS):
                if href not in selected:
                    selected.append(href)
        return selected

    def _detect_attack_surfaces(self, pages: list[PageSnapshot]) -> list[str]:
        found: list[str] = []
        has_parameter = any(
            self._is_same_origin(page.url, str(link.get("href", "")))
            and "?" in urljoin(page.url, str(link.get("href", "")))
            for page in pages
            for link in page.links
        ) or any(
            self._is_same_origin(page.url, str(form.get("action", "")) or page.url)
            and (
                str(form.get("method", "")).lower() == "get"
                or "id" in [str(name).lower() for name in form.get("inputs", [])]
            )
            for page in pages
            for form in page.forms
        )
        if has_parameter:
            found.append("parameter-injection")

        has_signature = any(
            "sign" in script.lower() or "token" in script.lower()
            for page in pages
            for script in page.scripts
        )
        if has_signature:
            found.append("frontend-signature")

        if not found:
            found.append("homepage-no-entry")
        return found

    def _detect_fingerprint_tags(self, pages: list[PageSnapshot]) -> list[str]:
        text = "\n".join(f"{page.title}\n{page.body_text}" for page in pages).lower()
        tags: list[str] = []
        for keyword in ("react", "vue", "angular", "next", "php", "django", "flask"):
            if keyword in text and keyword not in tags:
                tags.append(keyword)
        return tags

    def _build_evidence(self, first_page: PageSnapshot, pages: list[PageSnapshot]) -> str:
        links = ", ".join(self._select_follow_up_links(first_page.url, first_page))
        return f"visited={len(pages)} title={first_page.title} links={links}".strip()

    def _is_same_origin(self, base_url: str, candidate_url: str) -> bool:
        resolved = urljoin(base_url, candidate_url)
        return bool(resolved) and self._origin(base_url) == self._origin(resolved)

    def _origin(self, value: str) -> str:
        parsed = urlparse(value)
        return f"{parsed.scheme}://{parsed.netloc}".lower()

    def _run_command(self, command: list[str], timeout_seconds: int) -> dict:
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except FileNotFoundError as error:
            return {
                "success": False,
                "reason": "tool-missing",
                "stderr": str(error),
            }
        except subprocess.TimeoutExpired as error:
            stderr = error.stderr if isinstance(error.stderr, str) else ""
            if not stderr:
                stderr = str(error)
            return {
                "success": False,
                "reason": "timeout",
                "stderr": stderr,
            }

        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        if completed.returncode != 0:
            return {
                "success": False,
                "reason": "command-failed",
                "stderr": stderr,
                "stdout": stdout,
            }

        if not stdout.strip():
            return {"success": True, "data": {}}

        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            if "--json" in command:
                return {
                    "success": False,
                    "reason": "command-failed",
                    "error": "invalid-json-output",
                    "stdout": stdout,
                    "stderr": stderr,
                }
            return {"success": True, "data": {"raw": stdout}}

        if isinstance(parsed, dict) and "success" in parsed:
            return parsed
        return {"success": True, "data": parsed}


def _default_browser_args() -> str:
    return os.getenv("PENAGENT_BROWSER_ARGS", "--no-sandbox").strip()
